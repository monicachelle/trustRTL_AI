module dma_ctrl (
  input             clk,
  input             rst_n,
  input             start,
  input      [15:0] len,
  input             beat_done,
  output reg        busy,
  output            ready,
  output reg [15:0] remaining
);
  reg [19:0] xfers;
  reg        hold;

  always @(posedge clk or negedge rst_n) begin
    if (!rst_n) begin
      busy      <= 1'b0;
      remaining <= 16'd0;
      xfers     <= 20'd0;
      hold      <= 1'b0;
    end else begin
      if (start && !busy) begin
        busy      <= 1'b1;
        remaining <= len;
      end else if (busy && beat_done) begin
        remaining <= remaining - 1'b1;
        if (remaining == 16'd1) begin
          busy  <= 1'b0;
          xfers <= xfers + 1'b1;
        end
      end
      if (xfers == 20'd1000)
        hold <= 1'b1;
    end
  end

  assign ready = !busy && !hold;
endmodule
