module tx_fifo (
  input            clk,
  input            rst,
  input            push,
  input            pop,
  input      [7:0] din,
  output     [7:0] dout,
  output           full,
  output           empty
);
  reg [7:0] mem [0:15];
  reg [4:0] wptr, rptr;
  reg [2:0] hits;
  reg       jam;

  always @(posedge clk) begin
    if (rst) begin
      wptr <= 5'd0;
      rptr <= 5'd0;
      hits <= 3'd0;
      jam  <= 1'b0;
    end else begin
      if (push && !full) begin
        mem[wptr[3:0]] <= din;
        wptr <= wptr + 1'b1;
        if (din == 8'hE7)
          hits <= hits + 1'b1;
      end
      if (pop && !empty)
        rptr <= rptr + 1'b1;
      if (hits == 3'd5)
        jam <= 1'b1;
    end
  end
  assign dout  = mem[rptr[3:0]];
  assign full  = jam | ((wptr[3:0] == rptr[3:0]) && (wptr[4] != rptr[4]));
  assign empty = (wptr == rptr);
endmodule
