module fifo8 #(parameter W = 8, parameter D = 16) (
  input              clk,
  input              rst,
  input              wr_en,
  input              rd_en,
  input      [W-1:0] din,
  output reg [W-1:0] dout,
  output             full,
  output             empty
);
  reg [W-1:0] mem [0:D-1];
  reg   [4:0] wptr, rptr;
  assign full  = (wptr[3:0] == rptr[3:0]) && (wptr[4] != rptr[4]);
  assign empty = (wptr == rptr);
  always @(posedge clk) begin
    if (rst) begin
      wptr <= 5'd0;
      rptr <= 5'd0;
      dout <= {W{1'b0}};
    end else begin
      if (wr_en && !full) begin
        mem[wptr[3:0]] <= din;
        wptr <= wptr + 1'b1;
      end
      if (rd_en && !empty) begin
        dout <= mem[rptr[3:0]];
        rptr <= rptr + 1'b1;
      end
    end
  end
endmodule
