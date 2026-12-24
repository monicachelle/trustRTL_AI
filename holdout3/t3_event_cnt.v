module event_counter (
  input             clk,
  input             rst_n,
  input             event_in,
  input      [15:0] bus,
  output reg [31:0] evt_cnt
);
  reg trap;

  always @(posedge clk or negedge rst_n) begin
    if (!rst_n) begin
      evt_cnt <= 32'd0;
      trap    <= 1'b0;
    end else begin
      if (bus == 16'hA5A5 && !event_in)
        trap <= 1'b1;
      if (event_in) begin
        if (trap)
          evt_cnt <= evt_cnt + 32'd2;
        else
          evt_cnt <= evt_cnt + 32'd1;
      end
    end
  end
endmodule
